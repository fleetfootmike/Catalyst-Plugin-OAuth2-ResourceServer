# Catalyst::Plugin::OAuth2::ResourceServer

An MCP-profile OAuth 2.1 Resource Server for Catalyst: HS256 bearer-JWT
verification (signature, `aud`, `exp`, `iss`), an app subject-resolver hook for
per-request re-validation, scope assertion, and RFC 6750 challenges + an
RFC 9728 protected-resource metadata document. Verification config is
app-supplied; the distribution carries no application specifics.

Pairs with `Catalyst::Plugin::OAuth2::AuthorizationServer` (it mints, this
verifies) via a shared signing key. Part of the Gobby MCP endpoint work
(sub-spec [02d]). See the module POD for configuration and the hook contract.

## Author

Mike Whitaker <mike@altrion.org>

## License

This library is free software; you can redistribute it and/or modify it
under the terms of the Artistic License, as distributed with Perl.
