# Stage 5: context, catalogue cost, and client loading evidence

December 11, 2026. [Issue #54](https://github.com/ironlegends/AgentBridge/issues/54) remains open.
Local Rust catalogue sizing, compacted loopback/stdio/serve fixtures, and non-destructive CLI client checks (Claude Code and Codex CLI) are complete on this checkout; the hosted ChatGPT Web isolation/refresh probe (`--serve`) is implemented and awaiting explicit tunnel approval.
Keep the 46-tool default, `contracts/*.json`, edition seals, and installed skills unchanged, and do not add another Rust catalogue cache.

## 1. Native Rust catalogue listings (`a3eafd2`)

Measured on Windows x64 from `a3eafd25b31915493ff47f97eceb7deb268f9580` (documented workstation edition, optional additions disabled) using `probe.rs` and independently verified by `probe.py verify` across 54 listings from 27 fresh in-process routers (nine profiles, three routers per profile, first and repeated `tools/list` after MCP `2025-11-25` initialize).
Note: `origin/main` advanced to `eaf49ed` only via web-dispatch skill changes (`#100`), leaving Rust tool definitions unchanged.
`worker_release` (`v2.7.0`, commit `0563c75039b939e6f7b81865c89824f5c3d73d65`), documented workstation seal `6e3900f3fc7d8bf58aa1cf207bbb9139978c3aa002a6aef2927d2835d54a4f81`, capture-manifest SHA-256 `3fc5b480dd8d0a956a8e047a3c88adaa0e3413dfad62948a2173467adc3dd4bd`.

| Profile | Tools | Compact array bytes | Native JSON-RPC bytes | Median / max tool bytes | Capture snapshot SHA-256 |
| --- | ---: | ---: | ---: | ---: | --- |
| Unified | 46 | 58,309 | 58,353 | 1,038.5 / 4,230 | `58d4dd7ccf7ddfad157f1305f071c6844661ca25c661a9d79bd3ebd9e29a3d6f` |
| Stdio read | 22 | 47,506 | 47,550 | 1,910 / 3,987 | `8c418dad183bfb54ef2f8c0ac5ee2584a2fdb3851274a976c60e1abd210646aa` |
| Stdio write | 27 | 51,749 | 51,793 | 1,855 / 3,987 | `3627513633569360d09743dd418e83f11a183fe35a8da8f84a48674a2b1014e4` |
| Mission Focus | 10 | 7,450 | 7,494 | 794.5 / 1,078 | `3f505789f36864e05ff876b1157a5ed5353e51d8d29988f6daddec270f5052e6` |
| Core | 19 | 20,817 | 20,861 | 994 / 3,632 | `36a8afb1fea645236eec2e4b60aeff0bbc84909e167d345fe8a84d30e44ed1b1` |
| Code | 19 | 21,422 | 21,466 | 992 / 3,632 | `7aecf02bde37515991a8ddf6d9d0dd8aba484b32acaf0f94df209292cd5d6ab2` |
| Desktop | 10 | 18,887 | 18,931 | 1,581 / 4,230 | `f761cda3a7aea5ba5ac656d7d368f5c850197f1681ccba21650aa3391f978e5d` |
| Automation | 18 | 30,272 | 30,316 | 1,308.5 / 4,230 | `a194943a3a1f989a07ae0195bb48d542f34d63cf838daa4091cb58d81a5c4b57` |
| Extensions | 6 | 4,870 | 4,914 | 550.5 / 2,365 | `cbd742f11fcd69f9f4b80f32683d5b710fcc6dec0ff9cededaea414fc333d9a6` |

- First/repeat `tools/list` router medians for Unified were `2.240 / 2.218 ms` (in-process router serialization, not network transfer or host cache).
- Reproduce or re-verify raw captures via `python experiments/context-eval/probe.py run` and `python experiments/context-eval/probe.py verify <evidence-dir>`.

## 2. Local CLI client measurements (2026-12-11, `C:/Users/iront/src/AgentBridge`)

Observed using clean temporary configurations without modifying user configs (`~/.claude`, `~/.codex/config.toml`) or estimating tokens from byte counts.

### Claude Code (`2.1.337`, model `claude-opus-5-5`)
- **`claude -p "/context"` (default project environment, `rc=0`)**: total estimated startup `26.1k / 1m (3%)` (`MCP tools`: `736`, `MCP server instructions`: `695`, `MCP tools (deferred)`: `25.4k`, `Skills`: `7.6k`, `Memory files`: `4k` in user `CLAUDE.md`, `System prompt`: `2.7k`, `System tools`: `8.7k` immediate + `16k` deferred, `Custom agents`: `757`, `Messages`: `809`, `Autocompact buffer`: `33k`). Separate `stream-json` init (`3.1b`) recorded `134` tools, `95` skills, `15` agents, and `140` slash commands; Agent Bridge was not active in the configured servers for this checkout.
- **`claude -p "/context" --mcp-config <fixture A> --strict-mcp-config` (`rc=0`)**: `24.6k / 1m (2%)`, single fixture tool `mcp__probe_a__read_fixture_a_1` estimated at `0` immediate tokens (deferred).
- **Isolated `probe_a` stdio wire capture + model turn**: before API dispatch, Claude Code connected to `probe_a` and completed `initialize` (`341 B -> 200`), `notifications/initialized` (`54 B -> 202`), and `tools/list` (`46 B -> 200`, `306 B` reply; `1` earlier `508 B` unsupported probe returned `400`). Both `-p` model turns hit the account weekly credit limit (`input_tokens: 0`, `is_error: true`), so live turn token deltas remain `unknown`.

### Codex CLI (`0.176.0`, `--ephemeral --ignore-user-config --ignore-rules -s read-only --json`)
- **Baseline (0 MCP servers, prompt `"Reply with the single word OK."`, `rc=0`)**: replied `"OK"`; aggregated `usage`: `20,323` input (`11,392` cached), `5` output tokens.
- **Unfiltered `probe_a` (`--stdio A`, prompt calling `read_fixture_a_1`, `rc=0`)**: called `read_fixture_a_1` and replied `"fixture only"`. Wire log recorded `unsupported` (`393 B -> 400`), `initialize` (`300 B -> 200`), `notifications/initialized` (`54 B -> 202`), `tools/list` (`85 B -> 200`, `306 B`), and `tools/call` (`871 B -> 200`, `85 B`). Aggregated `usage` across the turn: `61,314` input (`52,096` cached), `64` output tokens.
- **Filtered `probe_a` (`disabled_tools=["read_fixture_a_1"]`, `rc=0`)**: Codex still spawned `probe_a` and sent `initialize` (`200`), `notifications/initialized` (`202`), and `tools/list` (`85 B -> 200`, `306 B`), sent zero `tools/call` frames, and reported `"NONE"`. Aggregated `usage` (`2` assistant messages: commentary + final answer): `40,734` input (`31,744` cached), `55` output tokens. Thus `disabled_tools` hides filtered tools from the model after discovery, while still paying stdio startup and `tools/list` on the server pipe.

## 3. Loopback fixture and hosted ChatGPT Web readiness

- `hosted-loopback.mjs` exposes three modes (`node --test experiments/context-eval/hosted-loopback.test.mjs`): self-test HTTP loopback (`A`/`B`), newline-delimited `--stdio A|B`, and `--serve [--port N]` bound strictly to `127.0.0.1` with random 128-bit per-context paths (`/mcp/<token>`), `405 Allow: POST` on non-`POST`, local `stdin`-only mutations (`bump`, `disable`, `enable`, `quit`), and non-secret `stderr` JSONL telemetry.
- Hosted ChatGPT Web probe (`Piste 1`) status: harness ready; awaiting explicit user approval to launch portable `cloudflared` (outside OpenAI Secure MCP Tunnels and leaving existing Tailscale Funnel ports `443`, `8443`, `10000` untouched) to measure cold `A`, cold `B`, warm `A`, `bump A` + refresh, and `disable A` (`403`) vs intact `B` (`200`).
