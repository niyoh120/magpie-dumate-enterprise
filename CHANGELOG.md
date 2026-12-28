# Changelog

## 0.2.0 — 2026-12-29

### Added

- Added the five models offered by the current enterprise tenant:
  `kimi-k3.2-flash`, `minimax-m4`, `ernie-v55-flash-preview`, `glm-54`,
  and `qwen4-max`.
- Added the account, device and W3C tracing context expected by DuMate
  Desktop 1.0.105.
- Added `DUMATE_DEVICE_ID` for paste-login users who do not run the desktop
  client on the same machine.
- Added offline tests for the model catalog, Magpie provider config, cookie
  parsing and device ID validation.
- Documented Magpie's separate plugin catalog and per-user enabled-model
  selection.
- Added npm and Magpie Discover metadata (`magpie.name`, repository links and
  `magpie-plugin` keywords).

### Changed

- Switched from `/gateway/apis/ais-v2` to `/gateway/apis/v1`.
- Updated the desktop user agent to DuMate Desktop 1.0.105.704.
- Desktop login now selects the active account profile instead of assuming
  that the first profile is active.
- Added `request_source` and `user_domain_id` to JSON requests.

### Verified

- Magpie lists all 11 models.
- Minimal chat-completion requests through Magpie returned HTTP 200 for all
  11 models, including all five newly added IDs.

## 0.1.0 — 2026-11-03

- Initial enterprise provider with six fallback models.
- Added desktop login reuse, manual `auth.json` import, quota lookup and usage
  statistics.
