package Catalyst::Plugin::OAuth2::ResourceServer;
use v5.36;
use Scalar::Util qw/blessed/;
use JSON::MaybeXS ();
use Try::Tiny;
use Catalyst::Plugin::OAuth2::ResourceServer::Server;
use Catalyst::Plugin::OAuth2::ResourceServer::Error;

our $VERSION = '0.001';

my $CONFIG_KEY = 'Catalyst::Plugin::OAuth2::ResourceServer';
my $SLOT       = 'Catalyst::Plugin::OAuth2::ResourceServer/ctx';
my $JSON       = JSON::MaybeXS->new( utf8 => 1, canonical => 1 );

sub _oauth_rs_config ( $c ) { return $c->config->{$CONFIG_KEY} // {} }

# Per-request engine built from config. Only the engine's own attrs are passed
# (StrictConstructor rejects the seam/metadata-only keys).
sub _oauth_rs_engine ( $c ) {
    my $cfg = $c->_oauth_rs_config;
    return Catalyst::Plugin::OAuth2::ResourceServer::Server->new(
        map { exists $cfg->{$_} ? ( $_ => $cfg->{$_} ) : () }
            qw/signing_key resource issuer jwt_alg leeway/
    );
}

# Write a WWW-Authenticate: Bearer challenge. $err is an optional ...::Error.
sub oauth_challenge ( $c, $err = undef ) {
    my $status = ( $err && $err->http_status ) ? $err->http_status : 401;
    my @p;
    push @p, qq{error="${\ $err->error}"}
        if $err && defined $err->error;
    push @p, qq{error_description="${\ $err->error_description}"}
        if $err && defined $err->error_description;
    push @p, qq{scope="${\ $err->scope}"}
        if $err && defined $err->scope;
    if ( $status == 401 ) {
        my $cfg = $c->_oauth_rs_config;
        my $url = $cfg->{resource_metadata_url}
            // ( ( $cfg->{issuer} // '' ) . '/.well-known/oauth-protected-resource' );
        push @p, qq{resource_metadata="$url"};
    }
    my $hdr = 'Bearer' . ( @p ? ' ' . join( ', ', @p ) : '' );

    my $res = $c->response;
    $res->status($status);
    $res->header( 'WWW-Authenticate' => $hdr );
    $res->header( 'Cache-Control'    => 'no-store' );
    $res->content_type('application/json');
    $res->body(
        $JSON->encode( { ( $err && defined $err->error ) ? ( error => $err->error ) : () } ) );
    return;
}

sub oauth_protect ( $c ) {
    my $auth = $c->request->header('Authorization') // '';
    # RFC 7235 auth-scheme names are case-insensitive.
    my ($jwt) = $auth =~ /\A Bearer \s+ (\S+) \z/xi;
    unless ( defined $jwt && length $jwt ) {
        $c->oauth_challenge;    # plain 401, missing token
        return 0;
    }

    my $claims = try {
        $c->_oauth_rs_engine->verify_token($jwt);
    }
    catch {
        my $err =
            ( blessed $_ && $_->isa('Catalyst::Plugin::OAuth2::ResourceServer::Error') )
            ? $_
            : Catalyst::Plugin::OAuth2::ResourceServer::Error->new(
            error => 'invalid_token', http_status => 401 );
        $c->oauth_challenge($err);
        undef;
    };
    return 0 unless $claims;

    my $identity;
    if ( $c->can('oauth_resolve_subject') ) {
        $identity = $c->oauth_resolve_subject($claims);
        unless ($identity) {
            # Generic description: do not distinguish "valid token, inactive
            # subject" from "invalid token" in the client-facing challenge.
            $c->oauth_challenge(
                Catalyst::Plugin::OAuth2::ResourceServer::Error->new(
                    error       => 'invalid_token',
                    http_status => 401,
                )
            );
            return 0;
        }
    }

    $c->stash->{$SLOT} = { claims => $claims, identity => $identity };
    return 1;
}

sub oauth_claims ( $c )   { return ( $c->stash->{$SLOT} // {} )->{claims} }
sub oauth_identity ( $c ) { return ( $c->stash->{$SLOT} // {} )->{identity} }

sub oauth_scopes ( $c ) {
    my $claims = $c->oauth_claims or return ();
    my $s = $claims->{scope};
    return () unless defined $s && length $s;
    return split ' ', $s;
}

sub oauth_assert_scope ( $c, @required ) {
    my %have = map { $_ => 1 } $c->oauth_scopes;
    my @missing = grep { !$have{$_} } @required;
    if (@missing) {
        $c->oauth_challenge(
            Catalyst::Plugin::OAuth2::ResourceServer::Error->new(
                error       => 'insufficient_scope',
                http_status => 403,
                scope       => join( ' ', @required ),
            )
        );
        return 0;
    }
    return 1;
}

sub oauth_protected_resource_metadata ( $c ) {
    my $cfg = $c->_oauth_rs_config;
    # RFC 9728 `resource` is a single identifier string. `resource` config may
    # be an arrayref (the engine matches aud against any of them); advertise the
    # first as the canonical resource id.
    my $resource = ref $cfg->{resource} eq 'ARRAY'
        ? $cfg->{resource}[0]
        : $cfg->{resource};
    my %doc = (
        resource                 => $resource,
        authorization_servers    => $cfg->{authorization_servers} // [],
        bearer_methods_supported => ['header'],
    );
    $doc{scopes_supported} = $cfg->{scopes_supported} if $cfg->{scopes_supported};
    my $res = $c->response;
    $res->status(200);
    $res->content_type('application/json');
    $res->header( 'Cache-Control' => 'no-store' );
    $res->body( $JSON->encode( \%doc ) );
    return;
}

=head1 NAME

Catalyst::Plugin::OAuth2::ResourceServer - MCP-profile OAuth 2.1 Resource
Server plugin for Catalyst

=head1 SYNOPSIS

    package MyApp;
    use Catalyst qw/+Catalyst::Plugin::OAuth2::ResourceServer/;

    __PACKAGE__->config(
        'Catalyst::Plugin::OAuth2::ResourceServer' => {
            signing_key           => $ENV{MCP_OAUTH_JWT_KEY},  # same key the AS mints with
            resource              => 'https://api.example/mcp',
            issuer                => 'https://api.example',
            authorization_servers => ['https://api.example'],
            scopes_supported      => ['gobby:read'],
        },
    );

    # re-validate the subject on every request; return undef to force a 401
    sub oauth_resolve_subject ( $c, $claims ) {
        my $user = MyApp::User->active->find( $claims->{sub} ) or return undef;
        return $user;
    }

    __PACKAGE__->setup;

    # in a controller
    sub mcp :Path('/mcp') :Args(0) {
        my ( $self, $c ) = @_;
        return unless $c->oauth_protect;
        return unless $c->oauth_assert_scope('gobby:read');
        # $c->oauth_identity / $c->oauth_claims now available
    }

Mount C<oauth_protected_resource_metadata> at
C</.well-known/oauth-protected-resource>.

=head1 CONFIGURATION

Configuration is supplied under the key C<Catalyst::Plugin::OAuth2::ResourceServer>
in the Catalyst app config. The seam reads keys by name, so a typo'd key is
silently ignored (a missing I<required> engine key such as C<signing_key> still
croaks at construction, but a typo'd C<authorization_servers> just yields an
empty list in the metadata document).

=over 4

=item C<signing_key> (required)

The symmetric key (plain string for HS256/HS384/HS512) used to verify bearer
JWTs. Must match the key the Authorization Server mints with.

=item C<resource> (required)

The resource identifier (URI string, or arrayref of URIs) used to verify the
C<aud> claim. The first element is advertised as the canonical resource id in
the metadata document.

=item C<issuer> (required)

The expected C<iss> claim value; tokens from other issuers are rejected.

=item C<jwt_alg>

The permitted JWT algorithm. Defaults to C<HS256>; supported values are
C<HS256>, C<HS384>, C<HS512>.

=item C<leeway>

Seconds of clock-skew leeway for C<exp> verification. Default 0.

=item C<authorization_servers>

Arrayref of Authorization Server URIs. Included in the RFC 9728 metadata
document; not used for token verification. A typo here yields an empty list
in the metadata — it is not caught at construction.

=item C<scopes_supported>

Optional arrayref of scope strings to advertise in the metadata document.

=item C<resource_metadata_url>

Optional override for the C<resource_metadata> URI embedded in 401 challenges.
Defaults to C<< $issuer . '/.well-known/oauth-protected-resource' >>.

=back

=head1 DESCRIPTION

Protects Catalyst routes with OAuth 2.1 bearer tokens: verifies the access-token
JWT, calls an app-supplied subject resolver, exposes claims/scopes, and emits
RFC 6750 challenges + an RFC 9728 protected-resource metadata document. The
verification engine lives in
L<Catalyst::Plugin::OAuth2::ResourceServer::Server>; this module is the thin
Catalyst seam.

=head1 METHODS

=head2 oauth_protect

    return unless $c->oauth_protect;

Extracts a C<Bearer> token from the C<Authorization> header (scheme name is
case-insensitive per RFC 7235), verifies it via the engine, and optionally
calls the app hook C<oauth_resolve_subject>. Returns true on success and stashes
identity + claims; writes a 401 challenge and returns false on failure.

=head2 oauth_assert_scope( @required )

    return unless $c->oauth_assert_scope('gobby:read', 'gobby:write');

Returns true if all required scopes are present in the verified token; writes a
403 C<insufficient_scope> challenge and returns false otherwise. Call after
C<oauth_protect>.

=head2 oauth_claims

Returns the raw decoded JWT claims hashref (after a successful C<oauth_protect>),
or C<undef>.

=head2 oauth_scopes

Returns the list of scopes from the token's C<scope> claim (split on whitespace),
or an empty list.

=head2 oauth_identity

Returns the identity value returned by C<oauth_resolve_subject> (if the hook was
defined), or C<undef>.

=head2 oauth_protected_resource_metadata

Emits the RFC 9728 protected-resource metadata JSON document with
C<Cache-Control: no-store>. Mount at
C</.well-known/oauth-protected-resource>.

=head2 oauth_challenge( $err )

    $c->oauth_challenge;                       # plain 401
    $c->oauth_challenge( $err_obj );           # 401/403 with error= params

Writes a C<WWW-Authenticate: Bearer> response. C<$err> is an optional
L<Catalyst::Plugin::OAuth2::ResourceServer::Error> object. 401 responses
always include a C<resource_metadata> parameter.

=head1 APP HOOKS

=head2 oauth_resolve_subject( $c, $claims )

Optional method the consuming application may define. Receives the Catalyst
context and the decoded JWT claims hashref; should return an identity value
(any truthy scalar or hashref) to allow the request, or C<undef> to reject
it with a generic 401 C<invalid_token> challenge.

=cut

1;
