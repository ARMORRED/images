# Arguments each tier passes to package/default.nix. hardened keeps every feature of
# the upstream image. locked is the most secure build, at the price of features and
# compatibility: a feature is judged by its effect on security, not by how many use it.
# What only adds attack surface is left out. A security control (access control,
# authentication, encryption, sandboxing, audit) stays unless an equal or stronger one does.
# image.nix, entrypoint.nix and locked/ hold the settings of the tier.
{
  hardened = { };

  locked = {
    # No code is generated at run time: no writable memory becomes executable, and LLVM
    # is not in the server.
    withJit = false;
    # No Kerberos library parses network input before the login. SCRAM-SHA-256 and TLS
    # client certificates authenticate, and TLS encrypts.
    withGssapi = false;
    # No OpenLDAP and Cyrus SASL, and no clear password that the server forwards to a
    # directory. SCRAM-SHA-256 and TLS client certificates authenticate.
    withLdap = false;
    # No module stack that asks the client for a clear password. SCRAM-SHA-256 and TLS
    # client certificates authenticate.
    withPam = false;
    # No libsystemd in the server: a container has no service manager to notify.
    withSystemd = false;
    # No libnuma in the server: the placement of shared memory protects nothing.
    withNuma = false;
    # No io_uring, a large interface of the kernel that container seccomp profiles block.
    withIoUring = false;
    # No libxml2 and libxslt parse data that a client sends.
    withXml = false;
    # A database login, a superuser included, runs no program, and reads and writes no
    # file of the server outside the data directory: a leaked password does not give the
    # TLS key or the container. Without tablespaces and the modules that run a command
    # or write files (basebackup_to_shell, basic_archive).
    withServerFiles = false;
    # No pg_hba.conf, a mounted one included, lets a client in without a password or
    # over the network without TLS.
    withOpenAccessRules = false;
    # A database login loads no native code that it wrote: libraries come from the
    # read-only library directory of the server.
    withExternalLibraries = false;
    # Only a superuser installs an extension, so a database owner reaches no more C code.
    withTrustedExtensions = false;
    # No extension opens connections to other servers or reads files of the server
    # (dblink, postgres_fdw, file_fdw), and no sample trigger that builds SQL from
    # its arguments (refint).
    withRemoteExtensions = false;
  };
}
