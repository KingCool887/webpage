# Render proxy diagnostics

The proxy serves `index.html` and forwards site requests from the embedded page. It removes incoming client-IP forwarding headers before sending requests upstream, so target sites see the proxy service's network address rather than the visitor's address. Run it with `npm start`; Render supplies the listening port through `PORT`. `users.json` controls which access keys are accepted.

## Capturing game startup errors

The injected page runtime reports uncaught JavaScript exceptions, unhandled promise rejections, failed element resources, and blocked service-worker registration attempts to the proxy. It sends only the event type, a shortened message, the source filename, and line/column numbers. It does not send cookies, request bodies, full source URLs, or stack traces. A page sends at most 30 reports per load; the server retains the newest 300 in memory. Target service workers are disabled because they would share the proxy's origin with the launcher and every proxied site. The Worker constructor observer is disabled so game workers use the browser's native constructor.

After deploying, reload the game and wait for its error screen. In Render's service logs, search for `[client-diag]`. These are the page-side errors associated with the load.

The proxy also logs `[game-net]` lines for Deadshot's startup files and matchmaking admission request. They include upstream status, content type, declared content length, elapsed time, and (for streamed files) actual bytes forwarded and whether the transfer completed. Query strings and response bodies are omitted.

The launcher does not set cross-origin isolation headers globally, so embedded sites can load their required cross-origin resources. Deadshot's proxied HTML still receives COEP and CORP headers for its Unity Web build; this does not guarantee cross-origin isolation inside an iframe, which can require COOP/COEP on the top-level document.

You can also open `/__logs` on the Render service while signed in. It returns the in-memory diagnostic entries as JSON. `/__logs?after=<id>` returns entries newer than the supplied numeric ID. Both routes require the normal proxy access cookie.

The in-memory list is cleared when Render restarts the process. Render's own console log retention is separate and may still preserve `[client-diag]` lines.

## Limits

These diagnostics do not decode encrypted reports sent by the game, or see failures that the game catches and handles internally. An empty diagnostic list means no captured page or worker exception was reported; it does not prove the game initialized successfully.
