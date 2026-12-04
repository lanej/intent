# <img src="docs/brand/intent-mark.svg" alt="" width="40" height="40" align="middle"> Intent

Intent lets a Go application or a command over SSH ask for one-time human approval on a Mac. You review the request, then choose whether to authenticate with Touch ID, Apple Watch, or your Mac password. The caller receives a request ID and a decision. Your password and biometric data stay with macOS.

```sh
intent request --reason 'Deploy revision abc123 to production' && ./deploy abc123
```

The shell runs `./deploy` only when Intent exits successfully. **Your application owns enforcement.** A remote caller supplies the reason shown on the Mac. Intent cannot verify that the caller carries out the action it described.

[Set up SSH](#approval-over-ssh) · [Use the Go SDK](#go-sdk) · [Approval boundaries](#approval-boundaries) · [Brand sheet](docs/brand/README.md)

## Install

**For the SSH setup below**, build the current source on the Mac and on any remote host that will run the CLI broker. The `v0.1.1` release predates `configure-ssh` and `serve-remote`. These commands require Go 1.26.11 or newer, Python 3, and Make.

```sh
git clone https://github.com/lanej/intent.git
cd intent
make install
export PATH="$HOME/.local/bin:$PATH"
```

**For the released CLI**, download the macOS or Linux archive for your architecture (arm64 or amd64), verify it against `SHA256SUMS`, then place `intent` on your `PATH`. Go users can install the same tag with `go install github.com/lanej/intent/cmd/intent@v0.1.1`. [Release downloads](https://github.com/lanej/intent/releases/tag/v0.1.1)

Native approval requires macOS 13 or later and a logged-in graphical session. Available methods depend on the Mac and its settings. The Go module and CLI embed ad-hoc-signed helper bundles. They require neither a separate app install nor Swift or CGo. The bundles have no Apple notarization. Windows has no native approval or SSH setup support.

## Approval over SSH

Use an existing SSH host alias. The example assumes `dev` connects as a user whose remote home is `/home/you`. Substitute your alias and remote home throughout.

1. **On the Mac**, configure the forward. Copy the `MacID` and `Socket` values from the printed JSON.

   ```sh
   intent configure-ssh --host dev --directory /home/you/.intent-approval
   ```

2. **On the remote host**, use an existing shell to start the broker before opening the forwarded connection. Replace `MAC_ROUTING_ID` with the printed `MacID`. The broker runs in the foreground. For ongoing use, run this command as a persistent user service.

   ```sh
   intent serve-remote --directory "$HOME/.intent-approval" --mac-id MAC_ROUTING_ID
   ```

3. **On the Mac**, open a connection using the configured alias.

   ```sh
   ssh dev
   ```

4. **In that remote shell**, set the socket to the printed `Socket` path and try a request. Approving it on the Mac prints the JSON decision followed by `Approval received.`

   ```sh
   export INTENT_APPROVAL_SOCKET="$HOME/.intent-approval/approval.sock"
   intent request --reason 'Test the approval connection' && printf 'Approval received.\n'
   ```

Add the export to your remote shell startup file (`~/.zshenv` for zsh, including noninteractive commands). Set it in the service environment for applications launched by a service manager. A Go application can also embed the broker with `intent.ServeRemoteBroker`. SDK clients only need a reachable socket. [Broker configuration](remote.go)

<details>
<summary>SSH configuration and transport details</summary>

`configure-ssh` installs a host-specific `Include` with one private `RemoteForward` and a `LocalCommand` that starts the Mac service on demand. Use one profile per alias. `--ssh-config` selects an absolute configuration file and `--executable` an absolute installed binary. Existing SSH settings and config symlinks are preserved. If your effective configuration already sets `LocalCommand`, resolve that conflict explicitly. `ClearAllForwardings=yes` or `PermitLocalCommand=no` can disable the setup.

The remote socket directory must be absolute, owned by the user, and mode `0700`. The full transport socket path, including two 32-character IDs, must fit in 103 bytes. The broker owns the stable `approval.sock`. Each SSH connection creates its own transport socket. The Mac ID routes requests to the configured Mac. Each new request selects its newest live transport by modification time, breaking ties by basename. A submitted request stays on that transport. The broker removes stale owned sockets only after a refused connection.

The hook waits for local readiness without running a remote command. Foreground, noninteractive, and `ssh -f` connections use the same setup. `ssh -G` prepares metadata without starting the service or UI. Concurrent SSH parsers get independent transport IDs. Neither the broker nor the Mac service opens or keeps alive an SSH connection. OpenSSH itself can outlive its remote shell while an approval channel remains open.

The legacy `intent ssh HOST` launcher and multiplexing hook require a remote Intent CLI. The older dotfiles `make intent-ssh` target does not configure the ordinary SSH flow above.

</details>

### Request outcomes

`intent request` writes `request_id` and `decision` as JSON when it receives a decision. Use the exit status to gate the action.

| Exit | Meaning |
| ---: | --- |
| 0 | `approved` |
| 1 | Operational or caller-context error |
| 2 | `denied` |
| 3 | `cancelled` |
| 4 | `timed_out` |
| 5 | `unavailable` |
| 6 | `busy` |

Requests last at most two minutes. `--timeout 30s` sets a shorter deadline. If the caller's own context expires first, it can receive an error before a timeout decision arrives.

## Go SDK

For the API documented on this branch, run `go get github.com/lanej/intent@main` in your application's module. Go records the resolved version in `go.mod`.

**Over SSH**, import `github.com/lanej/intent`. `ClientFromEnv` uses `INTENT_APPROVAL_SOCKET` when set. Otherwise, it discovers the legacy endpoint from an owned receipt associated with `SSH_CONNECTION`, waiting up to ten seconds within the caller's context. Use `intent.NewClient(socketPath)` to supply the path directly.

```go
client, err := intent.ClientFromEnv()
if err != nil {
    return err
}
result, err := client.Approve(ctx, intent.Request{Reason: "Publish build abc123"})
if err != nil {
    return err
}
if result.Decision != intent.Approved {
    return fmt.Errorf("publication requires approval (decision %s)", result.Decision)
}
return publish(ctx, "abc123")
```

Clients are safe for concurrent use. Each call opens a new connection and gets its own request ID. Reasons must be nonempty UTF-8 and fit in 4,096 bytes. Tabs and newlines are allowed. Other control or formatting characters are rejected. [Go client example](example_test.go)

**On a Mac**, import `github.com/lanej/intent/native` and pass `native.Review` the details the person should inspect. The embedded helper presents the card. **Approve** opens macOS authentication, **Use Password** requests password authentication, and **Deny**, Escape, or closing the card declines the request.

```go
result, err := native.Review(ctx, intent.Review{
    Title:   "Authorize deployment",
    Summary: "Target: production\nRevision: abc123",
    Details: changeSummary,
})
if err != nil {
    return err
}
if result.Decision != intent.Approved {
    return fmt.Errorf("deployment requires approval (decision %s)", result.Decision)
}
return deploy(ctx, "abc123")
```

`Review.Card` adds application branding, access facts, credential names and destinations, caller-labeled fields, and a notice. Supply display metadata only. Keep secret values out of the card and label caller-supplied claims. **Complete request** exposes the full summary and details. Native review on other platforms returns `Unavailable`. [Review limits](review.go) · [Structured card fields and limits](card.go)

<details>
<summary>See the native approval card for a Keylease request</summary>

<img src="docs/images/mac-approval-card-dark.png" width="420" alt="Native Mac review of a Keylease request showing credential names, caller-supplied context, and approval controls">

</details>

### Agent identity

On current `main`, an agent can attach its family and opaque session ID so the person knows which agent claims to be asking. This is caller-supplied context. Intent assigns a separate request ID for each approval.

```sh
intent request --reason 'Publish build abc123' --agent-type codex --agent-id thread-123
```

The CLI uses the first applicable identity source.

1. `--agent-type` and `--agent-id` together.
2. `INTENT_AGENT_TYPE` and `INTENT_AGENT_ID` together.
3. `CODEX_THREAD_ID`, falling back to `CODEX_SESSION_ID`, with type `codex`.

With no identity, the request remains unattributed. Partial or invalid explicit pairs are errors. SSH does not forward these variables by default. Pass both flags when invoking a remote client from another host.

The SDK takes an explicit `*intent.AgentIdentity` in `Request.Agent` or `Review.Agent`. It never reads identity from the environment. The type must fit in 64 UTF-8 bytes and the ID in 256, both nonempty and free of whitespace, control, or formatting characters. Agent-bearing requests require an updated client and Mac broker. Older brokers reject the field and the client never retries without it.

## Approval boundaries

- **One decision per request.** Each approval requires review and fresh OS authentication. One request may be pending per Mac profile service. Overlapping requests receive `Busy`.
- **A lost answer cannot authorize an action.** Cancellation, expiry, or transport loss cancels pending UI. `intent.ErrOutcomeUnknown` means a submitted request may have reached the Mac without a trustworthy reply. Stop the operation. Automatically repeating it can prompt a second time for the same action.
- **The endpoint cannot identify the remote process.** The review displays the configured host alias and service instance. Remote root or another process running as the same user can reach the endpoint. Same-user processes on the Mac are also outside the isolation boundary. The Mac ID, reason, and agent fields provide no proof of caller identity. Intent issues no signed receipts and supplies no privileged enforcement.
- **The cache contains the helper.** Its owner-only, content-addressed directory is `~/Library/Caches/dev.joshlane.intent`. The SDK verifies ownership, permissions, and contents before execution. To recover from corruption, remove the cache while reviews are idle. It is rebuilt from embedded assets. Neither the cache nor private SSH logs under `~/.intent-ssh/` retain approval reasons, credentials, or decisions.

## Development and operations

| Task | Command or guide |
| --- | --- |
| Build the CLI with the embedded helper | `make build` |
| Install, inspect, or restart managed services | `make install` and the [service lifecycle guide](LIFECYCLE.md) |
| Format, lint, or run the full strict Go checks and verify embedded assets | `make fmt`, `make lint`, `make check` |
| Cross-check Windows lint and reachable vulnerabilities | `make quality-windows` |
| Check the tracked quality configuration and pins | `source-code validate --strict` |
| Rebuild signed helpers on macOS with Xcode Command Line Tools | `make native`, then commit the bundles and manifest before tagging |
| Build the four release archives and checksums | `python3 scripts/release.py` |

Upgrading the installed CLI leaves existing services running their original builds. Use the service lifecycle guide when activating an update. The strict checks select the Go patch version in `go.mod` and include vet, unchecked errors, exhaustive enums and sum types, uncached race tests, and reachable-vulnerability analysis.

The integration tests exercise ordinary forwarding and the legacy launcher against a disposable loopback `sshd` with synthetic approvals.

```sh
INTENT_SSH_INTEGRATION=1 go test -v ./internal/approvalconfig -run TestOrdinaryOpenSSHIntegration
INTENT_SSH_INTEGRATION=1 go test -v ./internal/approvalssh -run TestOpenSSHIntegration
```

On macOS, `python3 scripts/check-native-card.py --output-dir /tmp/intent-card-captures` captures the production renderer without authenticating. For the human acceptance test, run `INTENT_NATIVE_ACCEPTANCE=1 go test -count=1 -v ./native -run TestHumanAcceptance`. Approve using an available method, use the password option on the second request, and deny the third. The [structured card prototype](experiments/mac-review/README.md) and [stable socket experiment](experiments/stable-socket/README.md) document earlier design work.

## Migrating from Keylease

| Keylease | Intent |
| --- | --- |
| `keylease approval request` | `intent request` |
| `keylease ssh HOST` | `ssh HOST` after configuring the forward |
| `github.com/lanej/keylease/approval` | `github.com/lanej/intent` |
| `KEYLEASE_APPROVAL_SOCKET` | `INTENT_APPROVAL_SOCKET` |

Update the CLI, imports, environment, and SSH configuration together. Intent provides no compatibility aliases. `make intent-ssh-remove` in the dotfiles repository retires the old managed configuration and leaves existing sessions running. Keylease uses the SDK for review and retains its own credential policy.

## License

[MIT](LICENSE). Intent was extracted from Keylease's approval implementation.
