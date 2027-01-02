## Code Style
- all generated functions should contain code comments.
- Never share mutable state without synchronization.
- Prefer channels for coordination; avoid mutexes unless required.
- All goroutines must have a cancellation path.
- Use `context.Context` for all I/O, RPC, and long‑running operations.