package Catalyst::Plugin::OAuth2::ResourceServer;
use v5.36;

our $VERSION = '0.001';

=head1 NAME

Catalyst::Plugin::OAuth2::ResourceServer - MCP-profile OAuth 2.1 Resource
Server plugin for Catalyst

=head1 DESCRIPTION

Protects Catalyst routes with OAuth 2.1 bearer tokens: verifies the access-token
JWT, calls an app-supplied subject resolver, exposes claims/scopes, and emits
RFC 6750 challenges + an RFC 9728 protected-resource metadata document. The
verification engine lives in
L<Catalyst::Plugin::OAuth2::ResourceServer::Server>; this module is the thin
Catalyst seam (added in a later task).

=cut

1;
