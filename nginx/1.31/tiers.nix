# Arguments each tier passes to package/default.nix. hardened keeps every feature of
# the upstream image; locked takes the highest security, whatever it breaks.
{
  hardened = { };

  locked = {
    withStream =
      false; # second proxy for any TCP and UDP protocol, with its own parsers
    withMail = false; # IMAP, POP3 and SMTP parsers before authentication
    withXslt = false; # XML parser and transformation language: libxml2, libxslt
    withDav = false; # lets clients write files
    withControlApi =
      false; # administration interface that reloads the configuration
    withHttp3 =
      false; # second transport: QUIC packet parsers reachable over UDP
    withMediaModules = false; # MP4, FLV and gzip parsers of the served files
    withRewriteModules = false; # parse and alter responses and copy requests
    withBackendProtocols = false; # more parsers of backend replies; HTTP stays
    withIndexing = false; # lists or picks files the site does not link
    withStatus = false; # monitoring interface
    withClientModules =
      false; # User-Agent and JSON body parsers, tracking cookie, image
    withPlugins =
      false; # load_module and engines load machine code named by the configuration
    withPcreJit = false; # writable memory that becomes executable
    withWeakPasswords =
      false; # fast or unsalted password hashes are guessed once the file leaks
    withRootStart = false; # no process of the server has a reason to be root
    withEntrypoint =
      false; # no shell runs scripts: mounted rules must not be dropped silently
    withStrictDefaults =
      true; # TLS 1.3, verified backends, no symlinks or alias traversal, short timeouts
    withDeepHardening =
      true; # SafeStack in the linked parsers, zeroed stack variables
  };
}
