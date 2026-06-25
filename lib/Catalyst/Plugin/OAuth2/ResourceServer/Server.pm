package Catalyst::Plugin::OAuth2::ResourceServer::Server;
use v5.36;
use Moo;
use Carp ();
use Try::Tiny;
use Crypt::JWT qw/decode_jwt/;
use Catalyst::Plugin::OAuth2::ResourceServer::Error;

our $VERSION = '0.001';

has signing_key => ( is => 'ro', required => 1 );
has resource    => ( is => 'ro', required => 1 );
has issuer      => ( is => 'ro', required => 1 );
has jwt_alg     => ( is => 'ro', default => 'HS256' );
has leeway      => ( is => 'ro', default => 0 );

use namespace::clean;
use MooX::StrictConstructor;

sub BUILD ( $self, $args ) {
    Carp::croak 'resource must be a non-empty scalar or arrayref'
        unless @{ $self->_resource_list };
    state %ALLOWED_ALG = map { $_ => 1 } qw/HS256 HS384 HS512/;
    Carp::croak 'jwt_alg must be one of HS256, HS384, HS512'
        unless $ALLOWED_ALG{ $self->jwt_alg };
}

# resource may be a scalar or arrayref; normalise to a list.
sub _resource_list ( $self ) {
    my $r = $self->resource;
    return ref $r eq 'ARRAY' ? [ @$r ] : defined $r && length $r ? [$r] : [];
}

sub _invalid ( $self, $desc ) {
    Catalyst::Plugin::OAuth2::ResourceServer::Error->throw(
        error             => 'invalid_token',
        error_description => $desc,
        http_status       => 401,
    );
}

# Verify a bearer JWT: signature + alg allowlist + exp (with leeway) + iss, then
# an explicit aud-membership check against our own resource(s). Returns the
# claims, or throws a 401 invalid_token (reason never leaked to the client).
sub verify_token ( $self, $jwt ) {
    my $claims = try {
        decode_jwt(
            token        => $jwt,
            key          => $self->signing_key,
            accepted_alg => [ $self->jwt_alg ],
            verify_exp   => 1,
            leeway       => $self->leeway,
            verify_iss   => $self->issuer,
        );
    }
    catch {
        $self->_invalid('token verification failed');
    };

    my @aud =
          ref $claims->{aud} eq 'ARRAY' ? @{ $claims->{aud} }
        : defined $claims->{aud}        ? ( $claims->{aud} )
        :                                 ();
    my %ok = map { $_ => 1 } @{ $self->_resource_list };
    $self->_invalid('audience mismatch')
        unless grep { $ok{$_} } @aud;

    return $claims;
}

1;
