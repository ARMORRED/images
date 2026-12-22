# Arguments each tier passes to package/default.nix. hardened keeps every feature of
# the upstream image; locked turns off features that few deployments need.
{
  hardened = { };

  locked = {
    withJit = false; # compiles queries to machine code; drops LLVM
    withGssapi = false; # Kerberos authentication and encryption
    withLdap = false; # LDAP authentication; drops OpenLDAP and Cyrus SASL
    withPam = false; # PAM authentication
    withSystemd = false; # service notification
    withSelinux = false; # sepgsql, labels of a host SELinux policy
    withNuma = false; # NUMA placement of shared memory
    withIoUring =
      false; # io_method=io_uring, which container seccomp profiles block
    withXml = false; # xml type functions and xml2; drops libxml2 and libxslt
  };
}
