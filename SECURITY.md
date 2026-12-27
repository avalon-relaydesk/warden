# Security policy

Security fixes target the latest published Alpha. Please use [GitHub private reporting](https://github.com/avalon-relaydesk/warden/security/advisories/new). If private reporting is unavailable, open a public issue requesting a private contact, with **no technical details**.

Include affected versions, expected behavior and a minimal synthetic reproduction. Do not submit tokens, private source, production logs or personal information. Rotate any exposed credentials through their issuer. We will coordinate validation and disclosure privately.

Keep the console on loopback. Use a trusted local registry stored outside target projects. Treat patches as untrusted until independently reviewed and tested. Never post the local database or give a host unrestricted access to worker credentials. See [host boundaries](docs/HOSTS.md).

请通过上方私密入口报告敏感问题。入口不可用时，只公开请求私下联系。
