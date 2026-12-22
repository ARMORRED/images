# Image archive: an uncompressed docker-archive of one root tree.
#
# name: image repository. tag: image tag. root: derivation whose tree becomes
# the image root filesystem. config: OCI image config. extraCommands: shell run
# in the root tree before the layer is written.
#
# Every image has /etc/passwd and /etc/group with root (uid 0) and nobody
# (uid 65534), so tools resolve user and group names. Neither has a login
# shell: /sbin/nologin is not in the image.
{ pkgs }:
{
  name,
  tag,
  root,
  config,
  extraCommands ? "",
}:
let
  accounts = pkgs.runCommand "image-accounts" { } ''
    mkdir -p $out/etc
    cat > $out/etc/passwd <<'EOF'
    root:x:0:0:root:/var/empty:/sbin/nologin
    nobody:x:65534:65534:nobody:/var/empty:/sbin/nologin
    EOF
    cat > $out/etc/group <<'EOF'
    root:x:0:
    nobody:x:65534:
    EOF
  '';
in
pkgs.dockerTools.buildImage {
  inherit
    name
    tag
    config
    extraCommands
    ;
  copyToRoot = [
    root
    accounts
  ];
  compressor = "none";
}
