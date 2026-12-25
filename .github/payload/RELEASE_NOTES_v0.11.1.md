# PC Guardian v0.11.1

## Audit-driven cache classification improvements
- Protect Windows INetCache `container.dat` index/control state from routine cleanup.
- Replace generic explanations for Overwolf, Epic Games Launcher, Riot Client and Telegram Desktop cache candidates with application-specific descriptions.
- Explain what may be rebuilt or re-downloaded and distinguish cache cleanup from uninstalling applications or deleting game/chat data.
- Preserve the existing review-only status for application caches and the existing process, identity, path and Recycle Bin safeguards.
- Add regression tests for all five audit findings.
