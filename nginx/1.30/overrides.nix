# Overlay applied to this line's nixpkgs before the package is built.
# Dependency pins and patches for this line go here, for example:
#
#   final: prev: {
#     openssl = prev.openssl.overrideAttrs (old: {
#       patches = (old.patches or [ ]) ++ [ ./patches/CVE-EXAMPLE.patch ];
#     });
#   }
final: prev:
{ }
