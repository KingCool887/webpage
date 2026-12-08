# Website Viewer Proxy

A Node.js web service that serves a simple viewer and forwards supported HTTP(S) page requests through the service. Run it locally with npm start; Render supplies the PORT environment variable. users.json contains the access keys.

## How it works

The viewer loads a selected site in an iframe. The server rebases links and redirects into a path containing the encoded origin, while a small page runtime rebases fetch, XHR, sendBeacon, and WebSocket requests. HTML and CSS response bodies are rewritten; other bodies stream through the proxy. The page remains in the computer's browser, so this is not a remote browser or a pixel stream.

The service rejects private and local target addresses. Access keys are exchanged for an HttpOnly cookie and are not forwarded to target sites. The proxy strips common client-IP forwarding headers before making upstream requests.

## Diagnostics

The injected runtime reports a limited number of uncaught script errors, rejected promises, failed element resources, and blocked service-worker registrations. Reports omit request bodies and full source URLs. Authenticated users can view the in-memory list at /__logs; it resets when the process restarts.

## Compatibility limits

Sites with service-worker requirements, strict origin-bound storage, cross-origin isolation, DRM video, WebRTC, or other browser security assumptions may not work in a path-rewriting proxy. Multiple proxied sites share the viewer's origin, so target service workers remain disabled. The target site's URL is represented in the proxy request path; this service does not hide it from the browser or from software inspecting browser requests.

A free Render web service may spin down while idle and take time to start again. That affects availability, not the proxy's request-rewriting behavior.
