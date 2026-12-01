---
name: herdr-veil
description: Request and inject secrets blindly through Herdr.app without exposing credentials in chat, prompts, transcripts, disk, or terminal PTYs.
---

# Using `herdr-veil`

Never ask the user to paste passwords, API keys, tokens, or passphrases in chat, and never write secrets to `.env` files, temp files, shell history, or CLI arguments.

## 1. MCP Harnesses (`agy`, `claude`, `codex`, `omp`)

1. Call the `request_secret` MCP tool:
   - `purpose`: Clear description of why the credential is needed.
   - `fields`: Optional list of `{ name, label?, masked? }` (defaults to one masked `secret` field).
   - `ttl_secs`: Optional in-memory lifetime in seconds (`1..=300`, default `60`).
   - `bind_command`: Recommended exact argv array (for example `["curl", "-fsS", "https://api.example.com"]`). The dialog displays this command and `herdr-veil exec` rejects any other command while destroying the `ref_id`.
2. Receive `{ status: "ok", ref_id, expires_in_secs, fields, bound_command }`. You never receive the secret value.
3. Run the target command once with `herdr-veil exec`:
   ```sh
   herdr-veil exec --ref <ref_id> --env secret=API_TOKEN -- curl -fsS https://api.example.com
   herdr-veil exec --ref <ref_id> --stdin -- docker login -u myuser --password-stdin
   herdr-veil exec --ref <ref_id> --fd 3 -- mytool --token-file /dev/fd/3
   ```
   - `ref_id` is single-use and zeroized immediately on `take`, expiration, or `bind_command` mismatch.
   - Both `stdout` and `stderr` are streamed through a chunk-safe redactor replacing raw, Base64, and URL-encoded forms with `[REDACTED]`.

## 2. Standalone Non-MCP Harnesses (`pi`, shell scripts)

Use `herdr-veil ask` to request and inject secrets in one zero-daemon process:

```sh
herdr-veil ask \
  --purpose "Authenticate npm publish" \
  --field token:masked \
  --env token=NPM_TOKEN \
  -- npm publish
```

Add `--field NAME:plain` for non-secret fields (such as usernames), `--stdin[=FIELD]`, or `--fd N[:FIELD]` (Unix).

## 3. Interactive Command Prompts (`sudo`, `ssh`, `git`)

Force askpass mode so tools prompt through Herdr.app instead of failing on a non-TTY terminal:

```sh
SUDO_ASKPASS="$(command -v herdr-veil-askpass)" sudo -A nixos-rebuild switch
SSH_ASKPASS="$(command -v herdr-veil-askpass)" SSH_ASKPASS_REQUIRE=force ssh user@host
GIT_ASKPASS="$(command -v herdr-veil-askpass)" GIT_TERMINAL_PROMPT=0 git fetch
```
