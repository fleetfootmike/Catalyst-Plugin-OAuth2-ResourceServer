use v5.36;
use Test::More;
use lib 't/lib';
use HTTP::Request::Common qw/GET/;
use JSON::MaybeXS qw/decode_json/;
use Crypt::JWT qw/encode_jwt/;

use Catalyst::Test 'TestApp';

my $KEY = 'resource-server-secret-key-0123456789';

sub token (%claims) {
    return encode_jwt(
        payload => {
            sub => 'user-1', aud => 'https://rs/mcp', iss => 'https://as',
            scope => 'gobby:read', exp => time + 60, %claims,
        },
        alg => 'HS256', key => $KEY,
    );
}
sub authget ( $path, $tok ) {
    my @h = defined $tok ? ( Authorization => "Bearer $tok" ) : ();
    return request( GET $path, @h );
}

# --- protected route: valid token passes, identity + scope available ---
{
    my $res = authget( '/secure', token() );
    is( $res->code, 200, 'valid bearer -> 200' );
    is( $res->content, 'ok:user-1:gobby:read', 'identity + scope visible to action' );
}

# --- the Bearer scheme name is case-insensitive (RFC 7235) ---
{
    my $res = request( GET '/secure', Authorization => 'bearer ' . token() );
    is( $res->code, 200, 'lowercase "bearer" accepted' );
}

# --- missing token -> 401 plain challenge (no error=) + resource_metadata ---
{
    my $res = authget( '/secure', undef );
    is( $res->code, 401, 'missing token -> 401' );
    my $wa = $res->header('WWW-Authenticate');
    like( $wa, qr/^Bearer/, 'Bearer challenge' );
    like( $wa, qr/resource_metadata="[^"]+"/, 'carries resource_metadata' );
    unlike( $wa, qr/error=/, 'no error= for a missing token' );
    is( $res->header('Cache-Control'), 'no-store', 'no-store' );
}

# --- bad token -> 401 with error="invalid_token" ---
{
    my $res = authget( '/secure', 'garbage' );
    is( $res->code, 401, 'bad token -> 401' );
    like( $res->header('WWW-Authenticate'), qr/error="invalid_token"/, 'invalid_token' );
}

# --- resolver rejects (subject not active) -> 401 ---
{
    my $res = authget( '/secure', token( sub => 'inactive' ) );
    is( $res->code, 401, 'resolver-rejected subject -> 401' );
    unlike( $res->header('WWW-Authenticate'), qr/error_description=/,
        'no account-state leak in the resolver-reject challenge' );
}

# --- insufficient scope -> 403 ---
{
    my $res = authget( '/secure-write', token() );   # only has gobby:read
    is( $res->code, 403, 'missing required scope -> 403' );
    like( $res->header('WWW-Authenticate'),
        qr/error="insufficient_scope"/, 'insufficient_scope' );
    like( $res->header('WWW-Authenticate'),
        qr/scope="gobby:themes:write"/, 'names the required scope' );
}

# --- RFC 9728 protected-resource metadata ---
{
    my $res = request( GET '/.well-known/oauth-protected-resource' );
    is( $res->code, 200, 'metadata 200' );
    my $m = decode_json( $res->content );
    is( $m->{resource}, 'https://rs/mcp', 'resource' );
    is_deeply( $m->{authorization_servers}, ['https://as'], 'authorization_servers' );
    is_deeply( $m->{bearer_methods_supported}, ['header'], 'bearer methods' );
    is_deeply( $m->{scopes_supported}, [ 'gobby:read', 'gobby:themes:write' ],
        'scopes_supported advertised' );
    is( $res->header('Cache-Control'), 'no-store', 'metadata no-store' );
}

done_testing;
